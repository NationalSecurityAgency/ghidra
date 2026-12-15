param(
    # `-Db` is not usable: PowerShell already aliases `db` to `-Debug`.
    [Parameter(Mandatory)] [string]$Database,
    [Parameter(Mandatory)] [string]$Tables,
    [string]$Oracle = '',
    [string]$Evidence = '',
    [string]$Dbdump = '',
    [string]$Project = '',
    [string]$ProjectName = 'verify-nojvm',
    # Pass -readOnly so opening the saved program cannot rewrite the database
    # between the Java oracle digest and the Rust verify (same guard as
    # verify-rawkey-read.ps1; the sha256 before/after check below enforces it).
    [switch]$ReadOnly,
    [string]$Program = '',
    [string]$Headless = ''
)

# One command for the slice-M3 "readable without a JVM" gate:
#   1. if -Oracle is empty, generate it with analyzeHeadless + TableDigest.java;
#   2. run `dbdump <Db> --verify <oracle>` and keep its exit code;
#   3. write both inputs and the result under -Evidence.
#
# The comparison itself lives in Rust (dbdump --verify); this script only orchestrates and
# never decides pass/fail by matching text. `ignoreFailures=true` in Gradle has taught us
# not to trust an exit code that a wrapper swallowed, so the dbdump exit code is propagated
# verbatim as this script's exit code.

$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path (Join-Path $PSScriptRoot '..\..\..')).Path
$Database = [IO.Path]::GetFullPath($Database)
if (-not (Test-Path -LiteralPath $Database)) { throw "database not found: $Database" }
if (-not $Dbdump) { $Dbdump = Join-Path $repo 'native\ghidra-native\target\release\dbdump.exe' }
if (-not (Test-Path -LiteralPath $Dbdump)) { throw "dbdump not found: $Dbdump (build it with cargo build --release)" }

function Quote([string]$v) {
    if ($v -match '\s' -and -not $v.StartsWith('"')) { return '"' + $v + '"' }
    return $v
}
function Write-Text([string]$Path, [string]$Text) {
    [IO.File]::WriteAllText($Path, $Text, (New-Object System.Text.UTF8Encoding($false)))
}

$headlessLog = ''
if (-not $Oracle) {
    if (-not $Project -or -not $Program) {
        throw "either pass -Oracle <file>, or pass both -Project and -Program to generate one"
    }
    if (-not $Headless) { $Headless = Join-Path $repo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat' }
    if (-not (Test-Path -LiteralPath $Headless)) { throw "analyzeHeadless not found: $Headless" }
    $scriptPath = Join-Path $repo 'Ghidra\Framework\DB\ghidra_scripts'
    $dbBefore = (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash
    $args = @(
        (Quote $Project), (Quote $ProjectName), '-process', (Quote $Program), '-noanalysis'
    )
    if ($ReadOnly) { $args += '-readOnly' }
    $args += @(
        '-scriptPath', (Quote $scriptPath), '-postScript', 'TableDigest.java', (Quote $Tables)
    )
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
    $headlessLog = $so.Result + $se.Result
    $dbAfter = if (Test-Path -LiteralPath $Database) { (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash } else { '' }
    if ($dbAfter -ne $dbBefore) {
        throw ("the Java pass changed $Database (hash $dbBefore -> '$dbAfter'): a saved program rewrote the " +
            "database, so the two digests would describe different bytes. Re-run with -ReadOnly or on a copy of the project.")
    }
    $oracle = Join-Path ([IO.Path]::GetTempPath()) ("nojvm-oracle-" + [guid]::NewGuid().ToString('N') + '.txt')
    $digestLines = @($headlessLog -split "`r?`n" |
        ForEach-Object { if ($_ -match '(DIGEST .+?)\s*\((?:[\w$]+\.java):\d+\)\s*$') { $Matches[1] } elseif ($_ -match '(DIGEST .+)$') { $Matches[1].Trim() } } |
        Where-Object { $_ })
    if (-not $digestLines) { throw "TableDigest.java produced no DIGEST line; see headless output`n$headlessLog" }
    # A digest is only comparable with the database file it was produced from: a fresh import
    # of the same corpus is a different file, and some keys embed wall-clock values. Stamp the
    # oracle so `dbdump --verify` refuses a foreign database instead of reporting reader
    # failures that are really mixing.
    $dbSha = (Get-FileHash -LiteralPath $Database -Algorithm SHA256).Hash
    # bytes + FNV-1a of the whole file, taken from dbdump itself so there is one implementation.
    $identity = (& $Dbdump $Database --identity 2>$null | Out-String).Trim()
    if ($identity -notmatch '^IDENTITY basename=(\S+) bytes=(\d+) fnv=([0-9a-f]{16})$') {
        $message = "dbdump --identity did not report the database fingerprint: '$identity'. " +
            "Rebuild it with cargo build --release in native\ghidra-native."
        throw $message
    }
    $dbBytes = $Matches[2]
    $provenance = ($identity -replace '^IDENTITY ', '# db ') +
        " sha256=$dbSha produced=$([DateTime]::UtcNow.ToString('yyyy-MM-ddTHH:mm:ssZ')) " +
        "by=$([IO.Path]::GetFileName($PSCommandPath))"
    Write-Text $oracle ($provenance + "`r`n" + ($digestLines -join "`r`n") + "`r`n")
} else {
    $oracle = [IO.Path]::GetFullPath($Oracle)
    if (-not (Test-Path -LiteralPath $Oracle)) { throw "oracle not found: $Oracle" }
}

$pinfo = New-Object System.Diagnostics.ProcessStartInfo
$pinfo.FileName = $Dbdump
$pinfo.Arguments = ((Quote $Database) + ' --verify ' + (Quote $oracle))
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
    $message = "dbdump did not report the oracle's database sha256 ($dbSha), so its " +
        "provenance check did not run and a foreign database could be reported as a " +
        "failure. Rebuild it with cargo build --release in native\ghidra-native.`n$stdout"
    throw $message
}
if ($Evidence) {
    $Evidence = [IO.Path]::GetFullPath($Evidence)
    New-Item -ItemType Directory -Force -Path $Evidence | Out-Null
    Copy-Item -LiteralPath $oracle -Destination (Join-Path $Evidence 'oracle.txt') -Force
    $report = @()
    $report += "db: $Database"
    $report += "db-sha256: $dbSha"
    $report += "db-bytes: $dbBytes"
    $report += "tables: $Tables"
    $report += "dbdump: $Dbdump"
    $report += "command: $($pinfo.Arguments)"
    $report += "exit: $code"
    $report += ''
    $report += '-- stdout --'
    $report += $stdout.TrimEnd()
    $report += '-- stderr --'
    $report += $stderr.TrimEnd()
    if ($headlessLog) { $report += '-- headless --'; $report += $headlessLog.TrimEnd() }
    Write-Text (Join-Path $Evidence 'verify.txt') (($report -join "`r`n") + "`r`n")
}

Write-Host $stdout.TrimEnd()
if ($stderr) { [Console]::Error.WriteLine($stderr.TrimEnd()) }
if ($Evidence) { Write-Host "evidence: $Evidence" }
exit $code
