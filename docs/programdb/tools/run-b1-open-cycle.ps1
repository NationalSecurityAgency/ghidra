param(
    [switch]$Native,
    [string]$SourceProject = "$env:TEMP\e2e-db4\on",
    [string]$Worktree = "D:\prog\github\ghidra-l1b1",
    [string]$MainRepo = "D:\prog\github\ghidra"
)

$ErrorActionPreference = 'Stop'
$mode = if ($Native) { 'native' } else { 'java' }
$out = Join-Path $Worktree "build\b1-open-cycle-$mode"
$project = Join-Path $out 'project'
$log = Join-Path $out 'run.log'
$json = Join-Path $out 'state.json'
$backup = Join-Path $out 'main-runtime-backup'
$mainJar = Join-Path $MainRepo 'Ghidra\Framework\DB\build\libs\DB.jar'
$mainDll = Join-Path $MainRepo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$wtJar = Join-Path $Worktree 'Ghidra\Framework\DB\build\libs\DB.jar'
$wtDll = Join-Path $Worktree 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$headless = Join-Path $MainRepo 'Ghidra\RuntimeScripts\support\analyzeHeadless.bat'
$scripts = (Join-Path $Worktree 'Ghidra\Framework\DB\ghidra_scripts') + ';' + (Join-Path $Worktree 'docs\programdb\tools')

function Restore-B1RuntimeFile {
    [CmdletBinding()]
    param(
        [Parameter(Mandatory = $true)][string]$BackupPath,
        [Parameter(Mandatory = $true)][string]$TargetPath,
        [Parameter(Mandatory = $true)][string]$Label,
        [TimeSpan]$Timeout = [TimeSpan]::FromSeconds(15)
    )

    $stopwatch = [System.Diagnostics.Stopwatch]::StartNew()
    $retryDelayMs = 200
    $attempt = 0
    $waitLimitSeconds = [math]::Round($Timeout.TotalSeconds, 3)

    while ($true) {
        $attempt++
        try {
            Copy-Item -LiteralPath $BackupPath -Destination $TargetPath -Force -ErrorAction Stop
            $backupHash = (Get-FileHash -LiteralPath $BackupPath -Algorithm SHA256 -ErrorAction Stop).Hash
            $targetHash = (Get-FileHash -LiteralPath $TargetPath -Algorithm SHA256 -ErrorAction Stop).Hash
            $backupLength = (Get-Item -LiteralPath $BackupPath -ErrorAction Stop).Length
            $targetLength = (Get-Item -LiteralPath $TargetPath -ErrorAction Stop).Length
            if ($backupHash -ne $targetHash -or $backupLength -ne $targetLength) {
                throw "Restored file verification failed for $Label ($TargetPath): hash or byte length differs from backup."
            }
            return
        }
        catch {
            $caught = $_
            $transient = $false
            $exception = $caught.Exception
            while ($null -ne $exception) {
                if ($exception -is [System.IO.IOException] -or
                    $exception -is [System.UnauthorizedAccessException]) {
                    $transient = $true
                    break
                }
                $exception = $exception.InnerException
            }
            if (-not $transient) { throw }

            $remainingMs = $Timeout.TotalMilliseconds - $stopwatch.Elapsed.TotalMilliseconds
            $sleepMs = if ($remainingMs -gt 0) {
                [int][math]::Min($retryDelayMs, [math]::Floor($remainingMs))
            } else {
                0
            }
            if ($sleepMs -le 0) {
                throw "RESTORE FAILED for $Label after $waitLimitSeconds-second wait limit: $($caught.Exception.Message). Backup preserved at $BackupPath"
            }
            Write-Warning "Transient error restoring $Label (attempt $attempt); retrying in $sleepMs ms."
            Start-Sleep -Milliseconds $sleepMs
            $retryDelayMs = [math]::Min($retryDelayMs * 2, 2000)
        }
    }
}

if (-not (Test-Path $SourceProject)) { throw "Source project not found: $SourceProject" }
if (-not (Test-Path $wtJar)) { throw "B1 DB.jar not found: $wtJar" }
if (-not (Test-Path $wtDll)) { throw "B1 native DLL not found: $wtDll" }
if (-not (Test-Path $headless)) { throw "Headless launcher not found: $headless" }

if (Test-Path $out) { Remove-Item -Recurse -Force $out }
New-Item -ItemType Directory -Path $out, $backup | Out-Null
Copy-Item $mainJar (Join-Path $backup 'DB.jar')
Copy-Item $mainDll (Join-Path $backup 'ghidra_native.dll')

$hadGhidraJavaOptions = Test-Path -LiteralPath 'Env:\GHIDRA_JAVA_OPTIONS'
$savedGhidraJavaOptions = $env:GHIDRA_JAVA_OPTIONS
$runPassed = $false

try {
    Copy-Item $wtJar $mainJar -Force
    Copy-Item $wtDll $mainDll -Force
    Copy-Item -Recurse $SourceProject $project

    $b1 = if ($Native) { 'true' } else { 'false' }
    $env:GHIDRA_JAVA_OPTIONS = "-Dghidra.db.nativeBufferMgr.enabled=true " +
        "-Dghidra.db.nativeManaged.enabled=$b1 " +
        "-Dghidra.db.nativeBufferMgr.dll=$mainDll --enable-native-access=ALL-UNNAMED"

    $headlessArgs = @(
        $project, 'proj1',
        '-process', 'WinHelloCPP.exe',
        '-noanalysis',
        '-scriptPath', $scripts,
        '-postScript', 'B1OpenCycleScript.java', '-expectNative', $b1,
        '-postScript', 'ExportStateScript.java', '-jsonOut', $json
    )
    $stdoutLog = "$log.stdout"
    $stderrLog = "$log.stderr"
    try {
        $headlessProcess = Start-Process -FilePath cmd.exe `
            -ArgumentList @('/c', "`"$headless`" $($headlessArgs -join ' ')") `
            -NoNewWindow -Wait -PassThru `
            -RedirectStandardOutput $stdoutLog -RedirectStandardError $stderrLog
        $headlessExitCode = $headlessProcess.ExitCode
        Copy-Item -LiteralPath $stdoutLog -Destination $log -Force
        [System.IO.File]::AppendAllText($log, [System.IO.File]::ReadAllText($stderrLog))
        if ($headlessExitCode -ne 0) {
            throw "Headless B1 $mode run failed with exit code $headlessExitCode; see $log"
        }
        $runPassed = $true
    }
    finally {
        Remove-Item -LiteralPath $stdoutLog, $stderrLog -Force -ErrorAction SilentlyContinue
    }
}
finally {
    $restoreErrors = @()
    $runtimeFiles = @(
        @{ Backup = (Join-Path $backup 'DB.jar'); Target = $mainJar; Label = 'DB.jar' },
        @{ Backup = (Join-Path $backup 'ghidra_native.dll'); Target = $mainDll; Label = 'ghidra_native.dll' }
    )
    foreach ($runtimeFile in $runtimeFiles) {
        try {
            Restore-B1RuntimeFile -BackupPath $runtimeFile.Backup -TargetPath $runtimeFile.Target -Label $runtimeFile.Label
        }
        catch {
            $restoreErrors += "$($runtimeFile.Label): $($_.Exception.Message)"
        }
    }

    if ($hadGhidraJavaOptions) {
        $env:GHIDRA_JAVA_OPTIONS = $savedGhidraJavaOptions
    }
    else {
        [Environment]::SetEnvironmentVariable('GHIDRA_JAVA_OPTIONS', $null, 'Process')
    }

    if ($restoreErrors.Count -gt 0) {
        throw "RESTORE FAILED: $($restoreErrors -join '; '). Backup preserved at $backup"
    }
    if ($runPassed) {
        Write-Output "B1_OPEN_CYCLE mode=$mode PASS log=$log state=$json restore=verified"
    }
}
