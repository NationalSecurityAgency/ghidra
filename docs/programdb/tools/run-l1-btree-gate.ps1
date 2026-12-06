# L1 B+1 real production fixed-tree gate. Builds default features, runs Rust
# smoke/lib and default Java scoped regressions, then enables all three switches
# with the release DLL for persistence/cross-open tests. The published DB DLL is
# moved aside only around real-mode Gradle runs and restored in finally.
param(
    [string]$Worktree = "D:\prog\github\ghidra-l1btree",
    [string]$Gradle = "C:/Users/qiang/.gradle/wrapper/dists/gradle-9.9.1-bin/dol8b552jwt4yhd7ihm3iahwb/gradle-9.9.1/bin/gradle.bat"
)
$ErrorActionPreference = 'Stop'
$repo = (Resolve-Path $Worktree).Path
$native = Join-Path $repo 'native/ghidra-native'
$evidence = Join-Path $repo 'build\l1-btree-gate'
if (Test-Path $evidence) { Remove-Item -Recurse -Force $evidence }
New-Item -ItemType Directory -Force -Path $evidence | Out-Null
$published = Join-Path $repo 'Ghidra\Framework\DB\build\os\win_x86_64\ghidra_native.dll'
$aside = "$published.l1btree-aside"
$defaultTests = @('db.DBRecordCodecTest', 'db.TableStorageRoutingTest', 'db.DBLongKeyTableTest',
    'db.DBIndexedTableTest', 'db.DBTest', 'db.TableConcurrencyTest', 'db.TableTest',
    'db.NativeTableStorageTest')

function Save-Hash([string]$Path, [string]$Name) {
    (Get-FileHash -Algorithm SHA256 $Path).Hash | Set-Content (Join-Path $evidence $Name)
}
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
function Assert-JunitGreen([string]$Label, [string[]]$ExpectedSuites = @(), [int]$MinimumTests = 0,
    [switch]$RequireNoSkips) {
    $results = Join-Path $repo 'Ghidra\Framework\DB\build\test-results\test'
    $reports = @(Get-ChildItem $results -Filter 'TEST-*.xml' -File -ErrorAction SilentlyContinue)
    if ($reports.Count -eq 0) { throw "$Label produced no JUnit XML" }
    $actualSuites = @($reports | ForEach-Object { $reportXml = [xml](Get-Content $_.FullName -Raw); $reportXml.testsuite.name })
    foreach ($expected in $ExpectedSuites) {
        if ($actualSuites -notcontains $expected) { throw "$Label missing expected JUnit suite: $expected" }
    }
    $tests = 0
    $executed = 0
    $skipped = 0
    $failures = 0
    $errors = 0
    foreach ($report in $reports) {
        [xml]$xml = Get-Content $report.FullName -Raw
        $suite = $xml.testsuite
        $tests += [int]$suite.tests
        $skipped += [int]$suite.skipped
        $failures += [int]$suite.failures
        $errors += [int]$suite.errors
    }
    $executed = $tests - $skipped
    if ($failures -ne 0 -or $errors -ne 0) {
        throw "$Label JUnit failures=$failures errors=$errors"
    }
    if ($executed -lt $MinimumTests) {
        throw "$Label executed tests=$executed below minimum=$MinimumTests"
    }
    if ($RequireNoSkips -and $skipped -ne 0) {
        throw "$Label JUnit skips=$skipped (zero required)"
    }
    "$Label JUnit GREEN reports=$($reports.Count) tests=$tests executed=$executed skipped=$skipped failures=$failures errors=$errors" |
        Set-Content (Join-Path $evidence "$Label-junit.txt")
}
function Invoke-Cargo([string]$Log, [string[]]$Arguments) {
    Invoke-Logged $Log 'cargo' $Arguments $native
}
function Invoke-Gradle([string]$Log, [string[]]$Tests, [switch]$Real, [string]$Dll = '') {
    $results = Join-Path $repo 'Ghidra\Framework\DB\build\test-results\test'
    if (Test-Path $results) { Remove-Item -Recurse -Force $results }
    $args = @('-p', $repo, ':DB:test', '--configure-on-demand') +
        $(foreach ($test in $Tests) { '--tests'; $test }) + @('--console=plain')
    if ($Real) { $args += @('-I', (Join-Path $repo 'docs\programdb\tools\native-table-real.init.gradle')) }
    if ($Dll) { $args += "-Pl1.btree.dll=$Dll" }
    Invoke-Logged $Log $Gradle $args
}

$moved = $false
$stagedTlb = $false
$stagedPublished = $false
$localTlb = Join-Path $repo 'dependencies\Debugger-agent-dbgeng\dbgmodel.tlb'
$siblingTlb = Join-Path (Split-Path $repo -Parent) 'ghidra\dependencies\Debugger-agent-dbgeng\dbgmodel.tlb'
$publishedCandidate = Join-Path $native 'target\release\ghidra_native.dll'
$originalHash = $null
$buildId = Join-Path $repo 'Ghidra\Framework\DB\build\resources\main\ghidra_native_build.properties'
$hadBuildId = Test-Path $buildId
$originalBuildId = if ($hadBuildId) { [IO.File]::ReadAllBytes($buildId) } else { $null }
try {
    if (Test-Path $aside) { throw "stale DLL aside file: $aside" }
    # Fresh worktrees may not have fetched the debugger's prebuilt TLB. Gradle
    # configures that unrelated project even for :DB:test; stage the sibling
    # checkout's copy only for this run and remove it in finally.
    if (!(Test-Path $localTlb) -and (Test-Path $siblingTlb)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $localTlb -Parent) | Out-Null
        Copy-Item $siblingTlb $localTlb
        $stagedTlb = $true
    }
    Push-Location $native
    try {
        Invoke-Cargo (Join-Path $evidence 'cargo-build.txt') @('build', '--release', '--target-dir', 'target-l1table')
        Invoke-Cargo (Join-Path $evidence 'cargo-lib.txt') @('test', '--lib')
        Invoke-Cargo (Join-Path $evidence 'cargo-smoke.txt') @('test', '--test', 'table_persistent_smoke')
    }
    finally { Pop-Location }
    $dll = Join-Path $native 'target-l1table\release\ghidra_native.dll'
    Save-Hash $dll 'release-dll.sha256'
    Get-Item $dll | Select-Object FullName, Length, LastWriteTimeUtc |
        ConvertTo-Json | Set-Content (Join-Path $evidence 'release-dll.json')

    Invoke-Gradle (Join-Path $evidence 'java-default.txt') $defaultTests
    Assert-JunitGreen 'java-default'
    # A fresh worktree may have no published DLL yet. Use the existing default
    # target artifact as a sentinel so the precedence move/restore path is still
    # exercised; finally removes only a sentinel this run staged.
    if (!(Test-Path $published) -and (Test-Path $publishedCandidate)) {
        New-Item -ItemType Directory -Force -Path (Split-Path $published -Parent) | Out-Null
        Copy-Item $publishedCandidate $published
        $stagedPublished = $true
    }
    if (Test-Path $published) {
        $originalHash = (Get-FileHash -Algorithm SHA256 $published).Hash
        Save-Hash $published 'published-dll-before.sha256'
        Move-Item $published $aside
        $moved = $true
    }
    Invoke-Gradle (Join-Path $evidence 'java-real.txt') @('db.NativeTablePersistenceTest') -Real
    Assert-JunitGreen 'java-real' -ExpectedSuites @('db.NativeTablePersistenceTest') -MinimumTests 4 -RequireNoSkips

    # NativeTableStorageTest retains the original variable-length ABI contract,
    # which is B+2 scope for the production engine. Run every assertion unchanged
    # against the explicit test-only engine, also in release mode.
    $contractDll = Join-Path $native 'target-l1table-test\release\ghidra_native.dll'
    Invoke-Cargo (Join-Path $evidence 'cargo-contract-build.txt') @(
        'build', '--release', '--features', 'test-table-engine', '--target-dir', 'target-l1table-test')
    Save-Hash $contractDll 'contract-dll.sha256'
    Invoke-Gradle (Join-Path $evidence 'java-contract.txt') @('db.NativeTableStorageTest') -Real -Dll $contractDll
    Assert-JunitGreen 'java-contract' -ExpectedSuites @('db.NativeTableStorageTest') -MinimumTests 1 -RequireNoSkips
    'PASS: real fixed-tree smoke plus fixed and variable/sparse Java/native cross-open and transaction lifecycle' |
        Set-Content (Join-Path $evidence 'gate-summary.txt')
}
finally {
    try {
        if ($moved) {
            Move-Item $aside $published -Force
            $moved = $false
            if ((Get-FileHash -Algorithm SHA256 $published).Hash -ne $originalHash) {
                throw 'published DLL restore hash mismatch'
            }
            Save-Hash $published 'published-dll-after.sha256'
            if ($stagedPublished) {
                Remove-Item $published -Force
                $stagedPublished = $false
            }
        }
    }
    finally {
        if ($stagedTlb) {
            Remove-Item $localTlb -Force
            $parent = Split-Path $localTlb -Parent
            if (@(Get-ChildItem $parent -Force).Count -eq 0) { Remove-Item $parent -Force }
        }
        if ($hadBuildId) {
            [IO.File]::WriteAllBytes($buildId, $originalBuildId)
        }
        elseif (Test-Path $buildId) {
            Remove-Item $buildId -Force
        }
    }
}
