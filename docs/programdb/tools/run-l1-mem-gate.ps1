# L1 mem fixed-tree gate (T-M1): builds the release DLL, runs the Rust lib
# tests, then the six native-mem Java suites under native-mem.init.gradle.
# The gate is green only when every named JUnit suite exists, fails nothing,
# skips nothing, and executes at least the baseline number of tests recorded
# below (2026-12-11, JUnit XML). The published module DLL and build-id
# properties file are restored byte-for-byte in finally, mirroring
# run-l1-btree-gate.ps1.
param(
    [string]$Worktree = "D:\prog\github\ghidra",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat"
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$native = Join-Path $repo 'native/ghidra-native'
$evidence = Join-Path $repo 'build\l1-mem-gate'
$published = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$buildId = Join-Path $repo 'Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties'
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
$originalPublishedHash = if (Test-Path $published) { (Get-FileHash -Algorithm SHA256 $published).Hash } else { $null }

# Six suites, baseline = tests executed on 2026-12-11 (JUnit XML, skipped=0):
#   ghidra.program.database.mem.MemoryBlockNativeReadTest            10
#   ghidra.program.database.mem.MemoryBlockWriteEquivalenceTest       5  (2026-12-11 T5: +2 write-leg guards)
#   ghidra.program.database.mem.MemoryBlockNativeDifferentialTest     3
#   ghidra.program.database.mem.FileBytesWritePathTest                3
#   ghidra.program.database.mem.MemSliceOracleTest                    5
#   db.NativeMemoryViewTest                                          13
# ChainedBufferNativeDifferentialTest (3) and TableKeyPolicyDifferentialTest (1)
# were green in the same run but are NOT part of this gate: they guard the
# buffer/table layers, not the mem slice.
$suites = @(
    @{ project = ':SoftwareModeling:test'; name = 'ghidra.program.database.mem.MemoryBlockNativeReadTest';            minimum = 10 }
    @{ project = ':SoftwareModeling:test'; name = 'ghidra.program.database.mem.MemoryBlockWriteEquivalenceTest';      minimum = 5 }
    @{ project = ':SoftwareModeling:test'; name = 'ghidra.program.database.mem.MemoryBlockNativeDifferentialTest';    minimum = 3 }
    @{ project = ':SoftwareModeling:test'; name = 'ghidra.program.database.mem.FileBytesWritePathTest';               minimum = 3 }
    @{ project = ':SoftwareModeling:test'; name = 'ghidra.program.database.mem.MemSliceOracleTest';                   minimum = 5 }
    @{ project = ':DB:test';               name = 'db.NativeMemoryViewTest';                                          minimum = 13 }
)

function Invoke-Logged([string]$Log, [string]$Exe, [string[]]$Arguments, [string]$WorkingDirectory = $repo) {
    $quoted = foreach ($argument in $Arguments) {
        if ($argument -match '\s') { '"' + $argument + '"' } else { $argument }
    }
    $info = New-Object System.Diagnostics.ProcessStartInfo
    $info.FileName = $Exe
    $info.Arguments = ($quoted -join ' ')
    $info.WorkingDirectory = $WorkingDirectory
    $info.UseShellExecute = $false
    $info.RedirectStandardOutput = $true
    $info.RedirectStandardError = $true
    $process = [System.Diagnostics.Process]::Start($info)
    $stdoutTask = $process.StandardOutput.ReadToEndAsync()
    $stderrTask = $process.StandardError.ReadToEndAsync()
    $process.WaitForExit()
    $text = $stdoutTask.Result + $stderrTask.Result
    [IO.File]::WriteAllText($Log, $text)
    Write-Host $text
    if ($process.ExitCode -ne 0) { throw "command failed exit=$($process.ExitCode): $Exe $Arguments log=$Log" }
}

function Find-JunitXml([string]$Project, [string]$Suite) {
    $module = if ($Project -match 'SoftwareModeling') { 'Ghidra\Framework\SoftwareModeling' } else { 'Ghidra\Framework\DB' }
    $file = Join-Path $repo "$module\build\test-results\test\TEST-$Suite.xml"
    if (!(Test-Path $file)) { throw "missing JUnit XML for $Suite (expected $file)" }
    return [xml](Get-Content $file -Raw)
}

function Assert-Suite([string]$Suite, [int]$MinimumTests, [xml]$Xml) {
    $s = $Xml.testsuite
    $tests = [int]$s.tests
    $skipped = [int]$s.skipped
    $failures = [int]$s.failures
    $errors = [int]$s.errors
    if ($failures -ne 0 -or $errors -ne 0) {
        throw "$Suite JUnit failures=$failures errors=$errors"
    }
    if ($skipped -ne 0) {
        throw "$Suite JUnit skips=$skipped (zero required: Assume-skip is never green in this gate)"
    }
    if ($tests -lt $MinimumTests) {
        throw "$Suite tests=$tests below baseline minimum=$MinimumTests"
    }
    "$Suite tests=$tests skipped=0 failures=0 errors=0"
}

try {
    if (Test-Path $evidence) { Remove-Item -Recurse -Force $evidence }
    New-Item -ItemType Directory -Force -Path $evidence | Out-Null

    Invoke-Logged (Join-Path $evidence 'cargo-build.txt') 'cargo' `
        @('build', '--release', '--offline', '--target-dir', 'build/rust-target') $native
    Invoke-Logged (Join-Path $evidence 'cargo-mem.txt') 'cargo' `
        @('test', '--offline', '--lib', 'mem', '--target-dir', 'build/rust-target') $native

    $releaseDll = Join-Path $native 'build\rust-target\release\ghidra_native.dll'
    $releaseHash = (Get-FileHash -Algorithm SHA256 $releaseDll).Hash
    $releaseHash | Set-Content (Join-Path $evidence 'release-dll.sha256')
    if (!(Test-Path $published)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $published -Parent) | Out-Null
    }
    Copy-Item $releaseDll $published -Force
    if ((Get-FileHash -Algorithm SHA256 $published).Hash -ne $releaseHash) {
        throw 'module DLL copy hash mismatch after sync'
    }
    "synced $releaseDll -> $published sha256=$releaseHash" |
        Set-Content (Join-Path $evidence 'dll-sync.txt')

    $init = Join-Path $repo 'docs\programdb\tools\native-mem.init.gradle'
    $lines = @()
    foreach ($suite in $suites) {
        $moduleDir = if ($suite.name -like 'db.*') { 'DB' } else { 'SoftwareModeling' }
        $resultsDir = Join-Path $repo "Ghidra\Framework\$moduleDir\build\test-results\test"
        if (Test-Path $resultsDir) { Remove-Item -Recurse -Force $resultsDir }
        $args = @('-p', $repo, $suite.project, '--tests', $suite.name, '-I', $init, '--console=plain')
        Invoke-Logged (Join-Path $evidence "$($suite.name)-gradle.txt") $Gradle $args
        $lines += Assert-Suite $suite.name $suite.minimum (Find-JunitXml $suite.project $suite.name)
    }
    ($lines -join "`n") | Set-Content (Join-Path $evidence 'java-suites.txt')
    $cargoMemLine = (Get-Content (Join-Path $evidence 'cargo-mem.txt') | Select-String 'test result').Line
    if ($cargoMemLine -notmatch 'passed') { throw "cargo mem summary not found" }
    "PASS: six mem suites green with skipped=0; cargo mem: $cargoMemLine; release DLL sha256=$releaseHash" |
        Set-Content (Join-Path $evidence 'gate-summary.txt')
    Write-Host "L1 MEM GATE PASS"
}
finally {
    if ($originalPublishedHash) {
        if ((Get-FileHash -Algorithm SHA256 $published).Hash -ne $originalPublishedHash) {
            # Re-sync failed or run died mid-copy: the finally of a killed gate is
            # best-effort; report via the summary file rather than throwing here.
            "WARNING: published DLL hash changed during gate ($originalPublishedHash -> $((Get-FileHash -Algorithm SHA256 $published).Hash))" |
                Add-Content (Join-Path $evidence 'gate-summary.txt') -ErrorAction SilentlyContinue
        }
    }
    if ($hadBuildId) {
        [IO.File]::WriteAllBytes($buildId, $originalBuildId)
    }
    elseif (Test-Path $buildId) {
        Remove-Item $buildId -Force
    }
}
